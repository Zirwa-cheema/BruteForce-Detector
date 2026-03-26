import javax.swing.*;             
import javax.swing.table.DefaultTableModel; 
import java.awt.*;                
import java.io.FileWriter;        
import java.io.IOException;       
import java.util.*;             
import java.util.Queue;

class Packet 
{
    String ip;      
    String status; 
    String time;    

    // Constructor
    public Packet(String ip, String status, String time) 
    {
        this.ip = ip;
        this.status = status;
        this.time = time;
    }
}

public class Main extends JFrame 
{
    private DefaultTableModel tableModel; 
    private JLabel alertLabel;           
    
    private Queue<Packet> monitoringQueue = new LinkedList<>(); //queue
    // Array Based Detection
    private String[] threatIPs = new String[100];  //Failed IP Record
    private int[] threatCounts = new int[100];      // (FAILED) count 
    private int uniqueIPCount = 0;                  // unique IPs 
    
    private final int THRESHOLD = 3;                // Limit: 3 failed attempts 

    public Main() 
    {
    // Window settings (Title, Size, aur Position) 
    setTitle("Brute Force Attack Detection System");
    setSize(850, 550);
    setDefaultCloseOperation(EXIT_ON_CLOSE);
    setLocationRelativeTo(null);
    setLayout(new BorderLayout()); 

    // HEADER 
    JLabel header = new JLabel(" Brute Force Attack Detection Dashboard", JLabel.CENTER);
    header.setFont(new Font("Times New Roman", Font.BOLD, 22));
    header.setOpaque(true);
    header.setBackground(Color.WHITE);
    header.setForeground(Color.BLACK);
    add(header, BorderLayout.NORTH); 

    // TABLE 
    tableModel = new DefaultTableModel(new String[]{"IP Address", "Status", "Time"}, 0);
    JTable table = new JTable(tableModel);
    add(new JScrollPane(table), BorderLayout.CENTER); 

    // BOTTOM PANEL (Alerts aur Button) 
    alertLabel = new JLabel(" System Status: Monitoring...", JLabel.CENTER);
    alertLabel.setFont(new Font("Times New Roman", Font.BOLD, 16));
    
    JButton exportBtn = new JButton("Export Logs");
    exportBtn.addActionListener(e -> exportLogs());

    JPanel southPanel = new JPanel(new BorderLayout());
    southPanel.add(alertLabel, BorderLayout.CENTER); // Alert message 
    southPanel.add(exportBtn, BorderLayout.EAST);  
    add(southPanel, BorderLayout.SOUTH);

    setVisible(true); 
    startSimulation(); // Network traffic generate 
}

private void startSimulation() 
{
 
    new Thread(() -> 
    {
        try 
        {
            // Sample IP addresses 
            String[] targets = {"10.0.0.5", "192.168.1.10", "172.16.0.1"};
            Random r = new Random();

            while (true) 
            {
                // Randomly aik IP aur SUCCESS/FAILED status select krna 
                String ip = targets[r.nextInt(targets.length)];
                boolean fail = r.nextBoolean();

                Packet p = new Packet(ip, fail ? "FAILED" : "SUCCESS", new Date().toString());
                monitoringQueue.add(p);

                // Dashboard table 
                SwingUtilities.invokeLater(() -> 
                {
                    tableModel.insertRow(0, new Object[]{p.ip, p.status, p.time});
                });

                if (fail) 
                {
                    int index = -1;
                    // Linear Search 
                    
                    for (int i = 0; i < uniqueIPCount; i++) 
                    {
                        if (threatIPs[i].equals(ip)) 
                        { 
                            index = i; 
                            break; 
                        }
                    }

                    if (index != -1) 
                    {
                      
                        threatCounts[index]++;
                    } 
                    else if (uniqueIPCount < 100) 
                    {
                       
                        threatIPs[uniqueIPCount] = ip;
                        threatCounts[uniqueIPCount] = 1;
                        index = uniqueIPCount;
                        uniqueIPCount++;
                    }

                    // Attack Detection
                   
                    if (index != -1 && threatCounts[index] >= THRESHOLD) 
                    {
                        SwingUtilities.invokeLater(() -> 
                        {
                            alertLabel.setText(" ALERT: Brute Force Attack from " + ip);
                            alertLabel.setForeground(Color.RED);
                        });
                    }
                }
                // 1.5 second
                Thread.sleep(1500);
            }
        } 
        catch (Exception e) 
        {}
    }).start();
}

    // exportLogs
    private void exportLogs() 
    {
       
        try (FileWriter writer = new FileWriter("security_logs.txt")) 
        {
            
            for (Packet p : monitoringQueue) 
            {
                writer.write(p.time + " | " + p.ip + " | " + p.status + "\n");
            }
           
            JOptionPane.showMessageDialog(this, "Logs Saved!");
        } 
        catch (IOException e) 
        {
           
        }
    }

   
    public static void main(String[] args) 
    {   
        SwingUtilities.invokeLater(Main::new);
    }
}